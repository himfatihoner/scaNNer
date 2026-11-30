package cvematch

// Regression test for the "Java Servlet/3.0 → CVE-2020-8570" false positive.
// techdetect fingerprints "Java" (a language) off an X-Powered-By: Servlet header
// with a servlet-spec version (3.0). The matcher used to emit a BARE "java"
// lookup key, which CVELookup matches cross-vendor against ANY "vendor:java" row —
// hitting kubernetes:java (CVE-2020-8570, affected <9.0.1); 3.0<9.0.1 passed the
// range check. Generic ecosystem tokens must not drive that bare match, while a
// real same-named product (vendor-qualified, e.g. python:python) must still match.

import (
	"strings"
	"testing"
)

func hasKey(keys []string, k string) bool {
	for _, x := range keys {
		if x == k {
			return true
		}
	}
	return false
}

func TestCandidateKeysSuppressGenericBareToken(t *testing.T) {
	// "Java" must NOT yield a bare cross-vendor "java" key (that hit kubernetes:java).
	jk := candidateCacheKeys("java", "Java")
	if hasKey(jk, "java") {
		t.Errorf("candidateCacheKeys(java) still emits bare 'java' (cross-vendor false-positive source): %v", jk)
	}
	// ...but a vendor-qualified key is fine (matches a real a:python:python CPE).
	pk := candidateCacheKeys("python", "Python")
	if hasKey(pk, "python") {
		t.Errorf("candidateCacheKeys(python) should drop bare 'python': %v", pk)
	}
	if !hasKey(pk, "python:python") {
		t.Errorf("candidateCacheKeys(python) must keep vendor-qualified 'python:python': %v", pk)
	}
	// A real product (not a generic token) MUST keep its bare cross-vendor key —
	// that's how a detected "nginx" reaches f5:nginx.
	nk := candidateCacheKeys("nginx", "nginx")
	if !hasKey(nk, "nginx") {
		t.Errorf("candidateCacheKeys(nginx) must keep bare 'nginx' (→ f5:nginx): %v", nk)
	}
}

func TestMatchInputJavaServletNoFalsePositive(t *testing.T) {
	// Fake cache: a bare "java" lookup would (as the real SQL does) return the
	// cross-vendor kubernetes:java CVE. The fix means "java" is never queried.
	lookup := func(key string) []CacheCVE {
		switch key {
		case "java": // cross-vendor bare — must NOT be queried for a generic token
			return []CacheCVE{{CVEID: "CVE-2020-8570", ProductKey: "kubernetes:java", VersionHi: "9.0.1", HiInc: false, Severity: "CRITICAL", CVSS: 9.1}}
		case "nginx": // bare, real product → f5:nginx
			return []CacheCVE{{CVEID: "CVE-TEST-NGINX", ProductKey: "f5:nginx", VersionHi: "2.0", HiInc: false, Severity: "HIGH", CVSS: 7.5}}
		case "python:python": // vendor-qualified generic → still a legit match
			return []CacheCVE{{CVEID: "CVE-TEST-PY", ProductKey: "python:python", VersionHi: "3.0", HiInc: false, Severity: "HIGH", CVSS: 7.5}}
		}
		return nil
	}

	// The reported false positive: Java "3.0" must NOT match CVE-2020-8570.
	if ms := matchInputCombined(Input{Product: "Java", Version: "3.0"}, lookup); len(ms) != 0 {
		t.Errorf("Java/3.0 should match nothing, got %d: %+v", len(ms), ms)
	}
	// Positive control 1: a real bare product still matches cross-vendor.
	if ms := matchInputCombined(Input{Product: "nginx", Version: "1.0"}, lookup); len(ms) != 1 {
		t.Errorf("nginx/1.0 should match f5:nginx (1 CVE), got %d", len(ms))
	}
	// Positive control 2: a generic token's VENDOR-QUALIFIED match survives, so
	// suppressing the bare match didn't kill real language-product CVEs.
	ms := matchInputCombined(Input{Product: "Python", Version: "2.0"}, lookup)
	if len(ms) != 1 || !strings.Contains(ms[0].CVE, "CVE-TEST-PY") {
		t.Errorf("Python/2.0 should still match python:python, got %+v", ms)
	}
}

// TestLanguageCategorySuppressesBareMatch proves the CATEGORY gate catches a
// language that is NOT in genericBareStop — so a future/unlisted language can't
// reintroduce the cross-vendor bare false positive.
func TestLanguageCategorySuppressesBareMatch(t *testing.T) {
	lookup := func(key string) []CacheCVE {
		if key == "elixir" { // bare cross-vendor key (elixir is NOT in genericBareStop)
			return []CacheCVE{{CVEID: "CVE-TEST-ELIXIR", ProductKey: "somevendor:elixir", VersionHi: "9.0", HiInc: false, Severity: "HIGH", CVSS: 7.5}}
		}
		return nil
	}
	// Control: with no category, the bare match fires (proves the fake lookup works).
	if ms := matchInputCombined(Input{Product: "Elixir", Version: "1.0"}, lookup); len(ms) != 1 {
		t.Fatalf("control: Elixir with no category should bare-match, got %d", len(ms))
	}
	// With Category=Language the bare match is suppressed even though "elixir"
	// is not in the token denylist.
	if ms := matchInputCombined(Input{Product: "Elixir", Version: "1.0", Category: "Language"}, lookup); len(ms) != 0 {
		t.Errorf("Elixir/Language should NOT bare-match (category gate), got %d: %+v", len(ms), ms)
	}
}

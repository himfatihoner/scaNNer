package nuclei

import "testing"

func TestHostLabelListsDomains(t *testing.T) {
	cases := []struct{ in []string; want string }{
		{nil, "(no targets)"},
		{[]string{"https://a.com/x"}, "a.com"},
		{[]string{"https://a.com/x", "http://a.com/y", "https://b.com"}, "a.com, b.com"},
		{[]string{"https://a.com", "https://b.com", "https://c.com", "https://d.com"}, "a.com, b.com, c.com, d.com"},
		{[]string{"https://h.com:8443/p"}, "h.com"},
	}
	for _, c := range cases {
		if got := hostLabel(c.in); got != c.want {
			t.Errorf("hostLabel(%v) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestHostLabelCaps(t *testing.T) {
	in := make([]string, 0, 15)
	for i := 0; i < 15; i++ {
		in = append(in, "https://h"+string(rune('a'+i))+".com")
	}
	got := hostLabel(in)
	// 12 shown + "(+3 more)"
	if wantSuffix := " (+3 more)"; len(got) < len(wantSuffix) || got[len(got)-len(wantSuffix):] != wantSuffix {
		t.Errorf("expected cap suffix, got %q", got)
	}
}

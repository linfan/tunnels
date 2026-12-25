package target

import (
	"testing"
)

// Export rule parsing must never panic and must never produce an inverted or
// empty port range.
func FuzzParseExportRule(f *testing.F) {
	for _, seed := range []string{"127.0.0.1:80", "10.0.0.0/24:8000-8100", "[::1]:80", "127.0.0.1:80@a+b", "bad", ""} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, spec string) {
		rule, err := ParseExportRule(spec, nil)
		if err != nil {
			return
		}
		if rule.PortFrom == 0 || rule.PortTo == 0 || rule.PortFrom > rule.PortTo {
			t.Fatalf("ParseExportRule(%q) = ports %d-%d", spec, rule.PortFrom, rule.PortTo)
		}
		if !rule.Prefix.IsValid() {
			t.Fatalf("ParseExportRule(%q) produced an invalid prefix", spec)
		}
	})
}

func FuzzValidateHost(f *testing.F) {
	for _, seed := range []string{"127.0.0.1", "example.com", "example.com.", "bad host", "", "fe80::1%eth0"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, host string) {
		if err := ValidateHost(host); err != nil {
			return
		}
		// A host that passes must also be safe to join into an address.
		if len(host) == 0 || len(host) > 253 {
			t.Fatalf("ValidateHost(%q) accepted a host of %d bytes", host, len(host))
		}
	})
}

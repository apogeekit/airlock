package commons

import (
	"strings"
	"testing"
)

func TestValidateDID(t *testing.T) {
	const prefix = "did:example:"
	longest := prefix + strings.Repeat("a", 2048-len(prefix))

	for _, tt := range []struct {
		name      string
		did       string
		wantValid bool
	}{
		{"PLC DID", "did:plc:ewvi7nxzyoun6zhxrhs64oiz", true},
		{"unrecognized method with valid syntax", "did:example:Alice_12.foo-bar:next", true},
		{"percent-encoded identifier", "did:web:alice.com%3A8443", true},
		{"maximum length", longest, true},
		{"over maximum length", longest + "a", false},
		{"missing scheme", "web:alice.com", false},
		{"uppercase scheme", "DID:web:alice.com", false},
		{"missing method separator", "did:web", false},
		{"empty method", "did::alice.com", false},
		{"empty identifier", "did:web:", false},
		{"uppercase method", "did:WEB:alice.com", false},
		{"non-ASCII lowercase method", "did:wéb:alice.com", false},
		{"digit in method", "did:web1:alice.com", false},
		{"trailing colon", "did:web:alice.com:", false},
		{"trailing percent", "did:web:alice.com%", false},
		{"path", "did:web:alice.com/path", false},
		{"query", "did:web:alice.com?x=1", false},
		{"fragment", "did:web:alice.com#key", false},
		{"Unicode identifier", "did:web:bücher.de", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if err := ValidateDID(tt.did); (err == nil) != tt.wantValid {
				t.Errorf("ValidateDID() error = %v, want valid = %t", err, tt.wantValid)
			}
		})
	}
}

func TestValidateHandle(t *testing.T) {
	maxLabel := strings.Repeat("a", 63)
	longest := strings.Join([]string{maxLabel, maxLabel, maxLabel, strings.Repeat("b", 61)}, ".")

	for _, tt := range []struct {
		name      string
		handle    string
		wantValid bool
	}{
		{"minimum length", "a.b", true},
		{"mixed case with digits and hyphens", "8.Sub-Domain.Example.COM", true},
		{"punycode", "xn--bcher-kva.de", true},
		{"reserved TLD is syntactically valid", "alice.invalid", true},
		{"maximum name and label lengths", longest, true},
		{"over maximum name length", longest + "b", false},
		{"over maximum label length", maxLabel + "a.com", false},
		{"single label", "alice", false},
		{"empty label", "alice..com", false},
		{"trailing root dot", "alice.com.", false},
		{"leading hyphen", "-alice.com", false},
		{"trailing hyphen", "alice-.com", false},
		{"underscore", "alice_bob.com", false},
		{"Unicode label", "bücher.de", false},
		{"non-ASCII digit", "alice\u0662.com", false},
		{"digit at the start of the TLD", "alice.1com", false},
		{"URI instead of a handle", "at://alice.com", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if err := ValidateHandle(tt.handle); (err == nil) != tt.wantValid {
				t.Errorf("ValidateHandle() error = %v, want valid = %t", err, tt.wantValid)
			}
		})
	}
}

func TestHandleTLD(t *testing.T) {
	for _, tt := range []struct {
		handle string
		want   string
	}{
		{"alice.com", "com"},
		{"Alice.Example.CoM", "com"},
		{"alice.XN--P1AI", "xn--p1ai"},
	} {
		t.Run(tt.handle, func(t *testing.T) {
			if got := HandleTLD(tt.handle); got != tt.want {
				t.Errorf("HandleTLD(%q) = %q, want %q", tt.handle, got, tt.want)
			}
		})
	}
}

func TestIsAllowedHandleTLD(t *testing.T) {
	for _, tt := range []struct {
		name      string
		env       string
		allowTest bool
	}{
		{"default environment", "", false},
		{"production", "production", false},
		{"development", "development", true},
		{"test", "test", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("APP_ENV", tt.env)
			if !IsAllowedHandleTLD("com") {
				t.Error("IsAllowedHandleTLD(\"com\") = false, want true")
			}
			for _, tld := range []string{"alt", "arpa", "example", "internal", "invalid", "local", "localhost", "onion"} {
				if IsAllowedHandleTLD(tld) {
					t.Errorf("IsAllowedHandleTLD(%q) = true, want false", tld)
				}
			}
			if got := IsAllowedHandleTLD("test"); got != tt.allowTest {
				t.Errorf("IsAllowedHandleTLD(\"test\") = %t, want %t", got, tt.allowTest)
			}
		})
	}
}

func TestNormalizeNSID(t *testing.T) {
	label := strings.Repeat("a", 63)
	domain := strings.Join([]string{label, label, label, label[:61]}, ".")
	longest := domain + "." + label
	for input, want := range map[string]string{
		"a.b.C":                  "a.b.C",
		"CoM.9-Apps.repo.getV2":  "com.9-apps.repo.getV2",
		"com.atproto.getSession": "com.atproto.getSession",
		longest:                  longest,
	} {
		if got, err := NormalizeNSID(input); err != nil || got != want {
			t.Errorf("NormalizeNSID(%q) = %q, %v, want %q", input, got, err, want)
		}
	}
	for _, invalid := range []string{
		"", ".a.b", "a.b", "a.b.", "a..b.c", "-a.b.c", "a.b-.c", "9a.b.c", "a.b.1x",
		"a.b.get-x", "a.b.get_x", "a.b.get#main", "a.b.get?x", "a.b.get/a", "a.b.%2f",
		"é.b.c", "a.b.É", "a.b.x\n", label + "x.b.c", domain + "x.c", "a.b." + label + "x",
	} {
		if _, err := NormalizeNSID(invalid); err == nil {
			t.Errorf("accepted invalid NSID %q", invalid)
		}
	}
}

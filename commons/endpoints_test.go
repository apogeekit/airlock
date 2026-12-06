package commons

import (
	"strings"
	"testing"
)

func TestBuildEndpointURL(t *testing.T) {
	tests := []struct {
		name   string
		origin string
		path   string
		want   string
	}{
		{
			name:   "handle DID path",
			origin: "https://user.example.com",
			path:   HandleDIDPath,
			want:   "https://user.example.com/.well-known/atproto-did",
		},
		{
			name:   "authorization metadata with trailing origin slash",
			origin: "https://auth.example.com/",
			path:   AuthorizationServerMetadataPath,
			want:   "https://auth.example.com/.well-known/oauth-authorization-server",
		},
		{
			name:   "protected resource metadata with explicit port",
			origin: "https://pds.example.com:8443/",
			path:   ProtectedResourceMetadataPath,
			want:   "https://pds.example.com:8443/.well-known/oauth-protected-resource",
		},
		{
			name:   "root endpoint",
			origin: "https://example.com/",
			path:   "/",
			want:   "https://example.com/",
		},
		{
			name:   "escaped endpoint path",
			origin: "https://example.com",
			path:   "/documents/a%2Fb/",
			want:   "https://example.com/documents/a%2Fb/",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := BuildEndpointURL(tt.origin, tt.path); got != tt.want {
				t.Errorf("BuildEndpointURL(%q, %q) = %q, want %q", tt.origin, tt.path, got, tt.want)
			}
		})
	}
}

func TestBuildDIDDocumentURL(t *testing.T) {
	t.Setenv("APP_ENV", "development")

	const plcDID = "did:plc:ewvi7nxzyoun6zhxrhs64oiz"
	const plcAlphabetBoundsDID = "did:plc:az27az27az27az27az27az27"
	maxLabel := strings.Repeat("a", 63)
	maxHostname := strings.Join([]string{maxLabel, maxLabel, maxLabel, strings.Repeat("b", 61)}, ".")
	tests := []struct {
		name    string
		did     string
		wantURL string
		wantErr string
	}{
		{name: "PLC directory", did: plcDID, wantURL: "https://plc.directory/" + plcDID},
		{name: "PLC Base32 alphabet boundaries", did: plcAlphabetBoundsDID, wantURL: "https://plc.directory/" + plcAlphabetBoundsDID},
		{name: "web well known document", did: "did:web:user.example.com", wantURL: "https://user.example.com/.well-known/did.json"},
		{name: "web mixed case hostname", did: "did:web:Sub-Domain.Example.COM", wantURL: "https://Sub-Domain.Example.COM/.well-known/did.json"},
		{name: "web numeric label", did: "did:web:8.cn", wantURL: "https://8.cn/.well-known/did.json"},
		{name: "web punycode hostname", did: "did:web:xn--bcher-kva.de", wantURL: "https://xn--bcher-kva.de/.well-known/did.json"},
		{name: "web maximum hostname and label sizes", did: "did:web:" + maxHostname, wantURL: "https://" + maxHostname + "/.well-known/did.json"},

		{name: "empty DID", did: "", wantErr: "must start with lowercase did:"},
		{name: "uppercase scheme", did: "DID:web:example.com", wantErr: "must start with lowercase did:"},
		{name: "empty method", did: "did::example.com", wantErr: "nonempty method"},
		{name: "empty identifier", did: "did:web:", wantErr: "nonempty method and identifier"},
		{name: "invalid method syntax", did: "did:WEB:example.com", wantErr: "lowercase ASCII letters"},
		{name: "DID exceeds length limit", did: "did:web:" + strings.Repeat("a", 2041), wantErr: "exceeds 2048 characters"},
		{name: "trailing colon", did: "did:web:example.com:", wantErr: "DID identifier must end"},
		{name: "trailing percent sign", did: "did:web:example.com%", wantErr: "DID identifier must end"},
		{name: "query", did: "did:web:example.com?key=value", wantErr: "invalid character"},
		{name: "fragment", did: "did:web:example.com#key", wantErr: "invalid character"},
		{name: "Unicode hostname", did: "did:web:bücher.de", wantErr: "invalid character"},
		{name: "unsupported method", did: "did:key:zExampleKey", wantErr: "unsupported DID method"},

		{name: "PLC identifier too short", did: "did:plc:" + strings.Repeat("a", 23), wantErr: "exactly 24 characters"},
		{name: "PLC identifier too long", did: "did:plc:" + strings.Repeat("a", 25), wantErr: "exactly 24 characters"},
		{name: "PLC uppercase letter", did: "did:plc:" + strings.Repeat("a", 23) + "A", wantErr: "lowercase Base32"},
		{name: "PLC digit below alphabet", did: "did:plc:" + strings.Repeat("a", 23) + "1", wantErr: "lowercase Base32"},
		{name: "PLC digit above alphabet", did: "did:plc:" + strings.Repeat("a", 23) + "8", wantErr: "lowercase Base32"},
		{name: "PLC punctuation", did: "did:plc:" + strings.Repeat("a", 23) + ".", wantErr: "lowercase Base32"},
		{name: "PLC percent escape", did: "did:plc:" + strings.Repeat("a", 21) + "%61", wantErr: "lowercase Base32"},

		{name: "web path segments", did: "did:web:example.com:users:alice", wantErr: "invalid did:web hostname"},
		{name: "web escaped path", did: "did:web:example.com%2Fusers", wantErr: "invalid did:web hostname"},
		{name: "web raw port", did: "did:web:example.com:8443", wantErr: "invalid did:web hostname"},
		{name: "web encoded port", did: "did:web:example.com%3A8443", wantErr: "invalid did:web hostname"},
		{name: "web localhost in development", did: "did:web:localhost", wantErr: "invalid did:web hostname"},
		{name: "web localhost with port in development", did: "did:web:localhost%3A3000", wantErr: "invalid did:web hostname"},
		{name: "web IPv4 address", did: "did:web:192.0.2.1", wantErr: "invalid did:web hostname"},
		{name: "web IPv6 address", did: "did:web:2001:db8::1", wantErr: "invalid did:web hostname"},
		{name: "web bare TLD", did: "did:web:com", wantErr: "invalid did:web hostname"},
		{name: "web empty label", did: "did:web:host..example.com", wantErr: "invalid did:web hostname"},
		{name: "web trailing root dot", did: "did:web:example.com.", wantErr: "invalid did:web hostname"},
		{name: "web leading hyphen", did: "did:web:-host.example.com", wantErr: "invalid did:web hostname"},
		{name: "web trailing hyphen", did: "did:web:host-.example.com", wantErr: "invalid did:web hostname"},
		{name: "web underscore", did: "did:web:my_host.example.com", wantErr: "invalid did:web hostname"},
		{name: "web numeric TLD prefix", did: "did:web:example.1com", wantErr: "invalid did:web hostname"},
		{name: "web label too long", did: "did:web:" + maxLabel + "a.com", wantErr: "invalid did:web hostname"},
		{name: "web hostname too long", did: "did:web:" + maxHostname + "b", wantErr: "invalid did:web hostname"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := BuildDIDDocumentURL(tt.did)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Errorf("BuildDIDDocumentURL(%q) error = %v, want error containing %q", tt.did, err, tt.wantErr)
				}
			} else if err != nil {
				t.Errorf("BuildDIDDocumentURL(%q) returned an unexpected error: %v", tt.did, err)
			}
			if got != tt.wantURL {
				t.Errorf("BuildDIDDocumentURL(%q) URL = %q, want %q", tt.did, got, tt.wantURL)
			}
		})
	}
}

func TestBuildDIDDocumentURLReservedTLDs(t *testing.T) {
	t.Setenv("APP_ENV", "development")

	for _, tld := range []string{"alt", "ARPA", "example", "internal", "invalid", "local", "localhost", "onion"} {
		t.Run(tld, func(t *testing.T) {
			did := "did:web:user." + tld
			got, err := BuildDIDDocumentURL(did)
			if got != "" || err == nil || !strings.Contains(err.Error(), "reserved TLD") {
				t.Errorf("BuildDIDDocumentURL(%q) = %q, %v, want empty URL and reserved TLD error", did, got, err)
			}
		})
	}
}

func TestBuildDIDDocumentURLTestTLD(t *testing.T) {
	const did = "did:web:Example.TEST"
	const endpoint = "https://Example.TEST/.well-known/did.json"
	tests := []struct {
		name string
		env  string
		want string
	}{
		{name: "default environment", env: ""},
		{name: "production", env: "production"},
		{name: "development", env: "development", want: endpoint},
		{name: "test", env: "test", want: endpoint},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("APP_ENV", tt.env)
			got, err := BuildDIDDocumentURL(did)
			if tt.want == "" {
				if err == nil || !strings.Contains(err.Error(), "reserved TLD") {
					t.Errorf("BuildDIDDocumentURL(%q) error = %v, want reserved TLD error", did, err)
				}
			} else if err != nil {
				t.Errorf("BuildDIDDocumentURL(%q) returned an unexpected error: %v", did, err)
			}
			if got != tt.want {
				t.Errorf("BuildDIDDocumentURL(%q) URL = %q, want %q", did, got, tt.want)
			}
		})
	}
}

package model

import (
	"fmt"
	"strings"
	"testing"
)

func TestParsePARResponse(t *testing.T) {
	const uri = "urn:ietf:params:oauth:request_uri:abc123"
	for _, seconds := range []int64{1, 90, 9_223_372_036} { // Largest whole seconds in a time.Duration.
		data := fmt.Sprintf(`{"request_uri":%q,"expires_in":%d,"extension":true,"REQUEST_URI":"urn:other"}`, uri, seconds)
		got, err := ParsePARResponse([]byte(data))
		if err != nil || got == nil || got.RequestURI != uri || got.ExpiresIn != seconds {
			t.Errorf("ParsePARResponse(%s) = (%+v, %v)", data, got, err)
		}
	}
}

func TestParsePARResponseInvalid(t *testing.T) {
	for _, tt := range []struct {
		name    string
		data    string
		wantErr string
	}{
		{"not an object", `[]`, "PAR response"},
		{"truncated", `{"request_uri":"urn:test","expires_in":90`, "PAR response"},
		{"trailing JSON", `{"request_uri":"urn:test","expires_in":90} {}`, "PAR response"},
		{"missing URI", `{"expires_in":90}`, "request_uri"},
		{"non-string URI", `{"request_uri":123,"expires_in":90}`, "request_uri"},
		{"wrong URI case", `{"REQUEST_URI":"urn:test","expires_in":90}`, "request_uri"},
		{"duplicate URI", `{"request_uri":"urn:test","request_uri":"urn:other","expires_in":90}`, "request_uri"},
		{"empty URI", `{"request_uri":"","expires_in":90}`, "request_uri"},
		{"blank URI", `{"request_uri":" \t","expires_in":90}`, "request_uri"},
		{"space in URI", `{"request_uri":"urn:example:bad value","expires_in":90}`, "request_uri"},
		{"control in URI", `{"request_uri":"urn:example:abc\n","expires_in":90}`, "request_uri"},
		{"non-ASCII URI", `{"request_uri":"urn:example:é","expires_in":90}`, "request_uri"},
		{"missing lifetime", `{"request_uri":"urn:test"}`, "expires_in"},
		{"wrong lifetime case", `{"request_uri":"urn:test","EXPIRES_IN":90}`, "expires_in"},
		{"duplicate lifetime", `{"request_uri":"urn:test","expires_in":0,"expires_\u0069n":90}`, "expires_in"},
		{"zero", `{"request_uri":"urn:test","expires_in":0}`, "expires_in"},
		{"negative", `{"request_uri":"urn:test","expires_in":-1}`, "expires_in"},
		{"fraction", `{"request_uri":"urn:test","expires_in":1.5}`, "expires_in"},
		{"string", `{"request_uri":"urn:test","expires_in":"90"}`, "expires_in"},
		{"duration overflow", `{"request_uri":"urn:test","expires_in":9223372037}`, "expires_in"},
		{"integer overflow", `{"request_uri":"urn:test","expires_in":9223372036854775808}`, "expires_in"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParsePARResponse([]byte(tt.data))
			if got != nil || err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("got (%+v, %v), want an error containing %q", got, err, tt.wantErr)
			}
		})
	}
}

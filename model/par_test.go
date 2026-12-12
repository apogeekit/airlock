package model

import (
	"fmt"
	"math"
	"testing"
	"time"
)

func TestParsePARResponse(t *testing.T) {
	const uri = "urn:ietf:params:oauth:request_uri:abc%2F123"
	for _, seconds := range []int64{1, 60, math.MaxInt64 / int64(time.Second)} {
		data := fmt.Sprintf(`{"request_uri":%q,"expires_in":%d,"REQUEST_URI":"other","extension":true}`, uri, seconds)
		got, err := ParsePARResponse([]byte(data))
		if err != nil || got == nil || got.RequestURI != uri || got.ExpiresIn != seconds {
			t.Errorf("ParsePARResponse(%s) = (%+v, %v)", data, got, err)
		}
	}
}

func TestParsePARResponseRejectsInvalidData(t *testing.T) {
	for _, data := range []string{
		``, `null`, `[]`, `"urn:example"`, `{`, `{}`,
		`{"request_uri":"urn:example","expires_in":60}{}`,
		`{"expires_in":60}`,
		`{"REQUEST_URI":"urn:example","expires_in":60}`,
		`{"request_uri":"urn:example","EXPIRES_IN":60}`,
		`{"request_uri":"one","request_uri":"two","expires_in":60}`,
		`{"request_uri":"urn:example","expires_in":0,"expires_\u0069n":60}`,
		`{"request_uri":"","expires_in":60}`,
		`{"request_uri":" \t","expires_in":60}`,
		`{"request_uri":42,"expires_in":60}`,
		`{"request_uri":"urn:example"}`,
		`{"request_uri":"urn:example","expires_in":null}`,
		`{"request_uri":"urn:example","expires_in":0}`,
		`{"request_uri":"urn:example","expires_in":-1}`,
		`{"request_uri":"urn:example","expires_in":0.5}`,
		`{"request_uri":"urn:example","expires_in":"60"}`,
		`{"request_uri":"urn:example","expires_in":9223372037}`,
		`{"request_uri":"urn:example","expires_in":9223372036854775808}`,
	} {
		if got, err := ParsePARResponse([]byte(data)); err == nil || got != nil {
			t.Errorf("ParsePARResponse(%q) = (%+v, %v), want nil and an error", data, got, err)
		}
	}
}

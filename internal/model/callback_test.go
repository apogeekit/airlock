package model

import (
	"strings"
	"testing"
)

func TestParseAuthorizationCallback(t *testing.T) {
	const common = "state=xyz789&iss=https%3A%2F%2Fauth.example.com"
	for _, tt := range []struct {
		name  string
		query string
		want  AuthorizationCallback
	}{
		{
			"success",
			"code=abc123&" + common,
			AuthorizationCallback{Code: "abc123", State: "xyz789", Issuer: "https://auth.example.com"},
		},
		{
			"denial",
			"error=access_denied&" + common,
			AuthorizationCallback{Error: "access_denied", State: "xyz789", Issuer: "https://auth.example.com"},
		},
		{
			"error description",
			common + "&error=access_denied&error_description=User+declined+%26+left",
			AuthorizationCallback{
				State: "xyz789", Issuer: "https://auth.example.com",
				Error: "access_denied", ErrorDescription: "User declined & left",
			},
		},
		{
			"decode once and ignore extensions",
			"code=a%2Bb%3D&state=x%252By&iss=https%3A%2F%2Fauth.example%3A8443&extra=1&extra=2&ERROR=ignored",
			AuthorizationCallback{Code: "a+b=", State: "x%2By", Issuer: "https://auth.example:8443"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseAuthorizationCallback(tt.query)
			if err != nil || got == nil || *got != tt.want {
				t.Fatalf("got (%+v, %v), want (%+v, nil)", got, err, tt.want)
			}
		})
	}
}

func TestParseAuthorizationCallbackInvalid(t *testing.T) {
	const (
		issuer  = "iss=https%3A%2F%2Fsensitive.example"
		common  = "state=sensitive-state&" + issuer
		success = common + "&code=sensitive-code"
		denial  = common + "&error=sensitive-error"
	)
	for _, tt := range []struct {
		name    string
		query   string
		wantErr string
	}{
		{"missing state", issuer + "&code=sensitive-code", "state"},
		{"empty state", issuer + "&state=&error=access_denied", "state"},
		{"duplicate state", success + "&st%61te=sensitive-state", "state"},
		{"missing issuer", "state=sensitive-state&code=sensitive-code", "iss"},
		{"missing issuer on denial", "state=sensitive-state&error=access_denied", "iss"},
		{"empty issuer", "state=sensitive-state&code=sensitive-code&iss=", "iss"},
		{"duplicate issuer", denial + "&" + issuer, "iss"},
		{"insecure issuer", "state=s&code=c&iss=http://sensitive.example", "iss"},
		{"issuer with path", "state=s&code=c&iss=https://sensitive.example/path", "iss"},
		{"malformed issuer on denial", "state=s&error=access_denied&iss=https://sensitive.example:bad", "iss"},
		{"neither outcome", common, "code"},
		{"both outcomes", success + "&error=sensitive-error", "error"},
		{"empty code", common + "&code=", "code"},
		{"empty error", common + "&error=", "error"},
		{"empty code with error", denial + "&code=", "code"},
		{"empty error with code", success + "&error=", "error"},
		{"duplicate code", success + "&code=sensitive-code", "code"},
		{"duplicate error", denial + "&error=sensitive-error", "error"},
		{"duplicate description", denial + "&error_description=sensitive-text&error_description=", "error_description"},
		{"malformed extension", success + "&extra=%zz", "query"},
		{"malformed parameter name", denial + "&%zz=value", "query"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseAuthorizationCallback(tt.query)
			if got != nil || err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("got (%+v, %v), want an error containing %q", got, err, tt.wantErr)
			}
			if strings.Contains(err.Error(), "sensitive") || strings.Contains(err.Error(), "%zz") {
				t.Fatalf("error exposed callback data: %v", err)
			}
		})
	}
}

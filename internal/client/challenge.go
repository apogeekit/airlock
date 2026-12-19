package client

import (
	"net/http"
	"regexp"
	"strings"

	"github.com/apogeekit/airlock/internal/model"
)

var authToken = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]+")

// Only an unambiguous DPoP challenge authorizes a retry (RFC 9449 §§7.1, 9).
// Commas can separate challenges or parameters, or occur inside quoted values.
func resourceDPoPError(resp *http.Response) string {
	if resp.StatusCode != http.StatusUnauthorized {
		return ""
	}
	var code string
	var seenDPoP bool
	s := strings.Trim(strings.Join(resp.Header.Values("WWW-Authenticate"), ","), " \t")
	for s != "" {
		scheme := authToken.FindString(s)
		if scheme == "" {
			return ""
		}
		dpop := strings.EqualFold(scheme, dpopHeader)
		if dpop {
			if seenDPoP {
				return ""
			}
			seenDPoP = true
		}
		s = s[len(scheme):]
		if s == "" {
			break
		}
		if s[0] == ',' {
			s = strings.TrimLeft(s[1:], " \t")
			continue
		}
		if s[0] != ' ' {
			return ""
		}
		s = strings.TrimLeft(s, " ")
		// Other schemes may carry a single token68 instead of parameters.
		if first, rest, _ := strings.Cut(s, ","); !dpop && model.ValidDPoPAccessToken(strings.TrimSpace(first)) {
			s = strings.TrimLeft(rest, " \t")
			continue
		}

		seen := make(map[string]bool)
		for {
			key := authToken.FindString(s)
			rest := strings.TrimLeft(s[len(key):], " \t")
			if len(seen) > 0 && !strings.HasPrefix(rest, "=") {
				break // The next token starts a new challenge.
			}
			key = strings.ToLower(key)
			if key == "" || seen[key] || !strings.HasPrefix(rest, "=") {
				return ""
			}
			seen[key] = true
			value, tail, ok := cutAuthValue(strings.TrimLeft(rest[1:], " \t"))
			if !ok {
				return ""
			}
			if dpop && key == "error" {
				code = value
			}
			s = strings.TrimLeft(tail, " \t")
			if s == "" {
				break
			}
			if s[0] != ',' {
				return ""
			}
			s = strings.TrimLeft(s[1:], " \t")
		}
	}
	return code
}

// An auth-param value is a token or an HTTP quoted-string (RFC 9110 §11.2).
func cutAuthValue(s string) (string, string, bool) {
	if !strings.HasPrefix(s, `"`) {
		value := authToken.FindString(s)
		return value, s[len(value):], value != ""
	}
	var value strings.Builder
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '"':
			return value.String(), s[i+1:], true
		case '\\':
			i++
			if i == len(s) {
				return "", "", false
			}
		}
		if s[i] < ' ' && s[i] != '\t' || s[i] == 0x7f {
			return "", "", false
		}
		value.WriteByte(s[i])
	}
	return "", "", false
}

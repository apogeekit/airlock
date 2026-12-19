package model

import (
	"errors"
	"net/url"
)

const (
	callbackCodeParam             = "code"
	callbackStateParam            = "state"
	callbackIssuerParam           = "iss"
	callbackErrorParam            = "error"
	callbackErrorDescriptionParam = "error_description"
)

// AuthorizationCallback holds either an authorization code or an OAuth error.
type AuthorizationCallback struct {
	Code             string
	State            string
	Issuer           string
	Error            string
	ErrorDescription string
}

// ParseAuthorizationCallback parses the redirect URI's raw query. An OAuth
// denial is a valid callback, not a parsing error. The caller must still match
// State and Issuer against the original authorization transaction.
func ParseAuthorizationCallback(rawQuery string) (*AuthorizationCallback, error) {
	query, err := url.ParseQuery(rawQuery)
	if err != nil {
		return nil, errors.New("authorization callback: malformed query")
	}

	callback := &AuthorizationCallback{
		Code:             query.Get(callbackCodeParam),
		State:            query.Get(callbackStateParam),
		Issuer:           query.Get(callbackIssuerParam),
		Error:            query.Get(callbackErrorParam),
		ErrorDescription: query.Get(callbackErrorDescriptionParam),
	}

	// Count occurrences separately from values: Get treats missing and empty alike.
	switch {
	case len(query[callbackStateParam]) != 1 || callback.State == "":
		return nil, errors.New("authorization callback: expected exactly one nonempty state")
	case len(query[callbackIssuerParam]) != 1 || callback.Issuer == "":
		return nil, errors.New("authorization callback: expected exactly one nonempty iss")
	case ValidateAuthorizationServerOrigin(callback.Issuer) != nil:
		return nil, errors.New("authorization callback: invalid issuer")
	case len(query[callbackCodeParam])+len(query[callbackErrorParam]) != 1 ||
		(callback.Code == "" && callback.Error == ""):
		return nil, errors.New("authorization callback: expected exactly one nonempty code or error")
	case len(query[callbackErrorDescriptionParam]) > 1:
		return nil, errors.New("authorization callback: duplicate error_description")
	}
	return callback, nil
}

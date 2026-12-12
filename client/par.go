package client

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/apogeekit/airlock/commons"
	"github.com/apogeekit/airlock/model"
)

const (
	maxPARResponseSize  = 64 << 10 // 64 KiB
	clientAssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
)

func buildPARRequestFactory(
	transaction *model.AuthorizationTransaction,
	signingKey *ecdsa.PrivateKey,
	loginHint string,
) RequestFactory {
	server := transaction.AuthorizationContext.AuthorizationServer
	params := url.Values{}
	params.Set("client_id", transaction.ClientID)
	params.Set("response_type", commons.OAuthResponseType)
	params.Set("redirect_uri", transaction.RedirectURI)
	params.Set("scope", transaction.Scope)
	params.Set("state", transaction.State)
	params.Set("code_challenge", transaction.PKCE.Challenge)
	params.Set("code_challenge_method", commons.PKCEChallengeMethod)
	params.Set("client_assertion_type", clientAssertionType)
	if loginHint != "" {
		params.Set("login_hint", loginHint)
	}

	return func(ctx context.Context) (*http.Request, error) {
		// A nonce retry keeps the authorization parameters but needs a new jti.
		assertion, err := model.SignClientAssertion(signingKey, params.Get("client_id"), server.Issuer, time.Now())
		if err != nil {
			return nil, err
		}
		form := maps.Clone(params)
		form.Set("client_assertion", assertion)
		body := strings.NewReader(form.Encode())
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, server.PushedAuthorizationRequestEndpoint, body)
		if err != nil {
			return nil, fmt.Errorf("create PAR request: %w", err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Accept", "application/json")
		return req, nil
	}
}

func (c *atProtoOAuthClient) pushAuthorizationRequest(
	ctx context.Context,
	transaction *model.AuthorizationTransaction,
	signingKey *ecdsa.PrivateKey,
	loginHint string,
) (*model.PARResponse, error) {
	switch {
	case transaction == nil:
		return nil, errors.New("push authorization request: transaction is required")
	case transaction.IsExpired(time.Now()):
		return nil, fmt.Errorf("push authorization request: %w", model.ErrLoginNotFound)
	case signingKey == nil:
		return nil, errors.New("push authorization request: signing key is required")
	case transaction.DPoPKey() == nil || transaction.DPoPNonces() == nil:
		return nil, errors.New("push authorization request: transaction is missing DPoP state")
	case strings.TrimSpace(transaction.AuthorizationContext.AuthorizationServer.PushedAuthorizationRequestEndpoint) == "":
		return nil, errors.New("push authorization request: PAR endpoint is required")
	case strings.TrimSpace(transaction.RedirectURI) == "":
		return nil, errors.New("push authorization request: redirect URI is required")
	case strings.TrimSpace(transaction.Scope) == "":
		return nil, errors.New("push authorization request: scope is required")
	case strings.TrimSpace(transaction.State) == "":
		return nil, errors.New("push authorization request: state is required")
	case strings.TrimSpace(transaction.PKCE.Challenge) == "" || strings.TrimSpace(transaction.PKCE.Verifier) == "":
		return nil, errors.New("push authorization request: PKCE challenge and verifier are required")
	}

	// The transaction can expire while the server is issuing a nonce challenge.
	ctx, cancel := context.WithDeadline(ctx, transaction.ExpiresAt)
	defer cancel()

	build := buildPARRequestFactory(transaction, signingKey, loginHint)
	resp, err := c.sendDPoPRequest(ctx, transaction.DPoPKey(), transaction.DPoPNonces(), "", build)
	if err != nil {
		return nil, fmt.Errorf("push authorization request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusCreated {
		return nil, fmt.Errorf("push authorization request: unexpected HTTP status %d", resp.StatusCode)
	}
	data, err := readJSONResponseBody(resp, maxPARResponseSize)
	if err != nil {
		return nil, fmt.Errorf("push authorization request: %w", err)
	}
	return model.ParsePARResponse(data)
}

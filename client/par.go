package client

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/apogeekit/airlock/model"
)

const (
	jwtBearerAssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
	maxPARResponseSize     = 64 << 10 // 64 KiB
)

type parResult struct {
	model.PARResponse
	receivedAt time.Time
}

func buildPARRequestFactory(
	transaction *model.AuthorizationTransaction,
	signingKey *ecdsa.PrivateKey,
	loginHint string,
) RequestFactory {
	return func(ctx context.Context) (*http.Request, error) {
		server := &transaction.AuthorizationContext.AuthorizationServer
		// A nonce retry needs a new assertion with its own JWT ID.
		assertion, err := transaction.SignClientAssertion(signingKey, time.Now())
		if err != nil {
			return nil, err
		}
		form := url.Values{
			"client_id":             {transaction.ClientID},
			"redirect_uri":          {transaction.RedirectURI},
			"scope":                 {transaction.Scope},
			"state":                 {transaction.State},
			"response_type":         {"code"},
			"code_challenge":        {transaction.PKCE.Challenge},
			"code_challenge_method": {"S256"},
			"client_assertion_type": {jwtBearerAssertionType},
			"client_assertion":      {assertion},
		}
		if loginHint != "" {
			form.Set("login_hint", loginHint)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, server.PushedAuthorizationRequestEndpoint, strings.NewReader(form.Encode()))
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
) (*parResult, error) {
	if transaction == nil {
		return nil, errors.New("push authorization request: transaction is required")
	}
	if transaction.IsExpired(time.Now()) {
		return nil, errors.New("push authorization request: transaction expired")
	}
	if transaction.RedirectURI == "" || transaction.Scope == "" || transaction.State == "" ||
		transaction.PKCE.Verifier == "" || transaction.PKCE.Challenge == "" {
		return nil, errors.New("push authorization request: incomplete authorization transaction")
	}

	// The transaction can expire while waiting for a nonce challenge.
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
	// Time spent reading the body counts against the request URI's lifetime.
	receivedAt := time.Now()
	data, err := readJSONResponseBody(resp, maxPARResponseSize)
	if err != nil {
		return nil, fmt.Errorf("push authorization request: %w", err)
	}
	par, err := model.ParsePARResponse(data)
	if err != nil {
		return nil, err
	}
	return &parResult{PARResponse: *par, receivedAt: receivedAt}, nil
}

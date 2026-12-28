package client

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"net/http"
	"net/url"

	"github.com/apogeekit/airlock/internal/model"
)

func buildRefreshRequestFactory(session *model.Session, signingKey *ecdsa.PrivateKey) requestFactory {
	return func(ctx context.Context) (*http.Request, error) {
		form := url.Values{
			"client_id":     {session.ClientID},
			"grant_type":    {"refresh_token"},
			"refresh_token": {session.RefreshToken},
		}
		endpoint := session.AuthorizationContext.AuthorizationServer.TokenEndpoint
		return newOAuthFormRequest(ctx, endpoint, form, session, signingKey)
	}
}

func (c *Client) refreshSession(ctx context.Context, session *model.Session) (*model.Session, error) {
	if session == nil || session.AuthorizationContext.Identity.DID == "" {
		return nil, errors.New("refresh session: session and account are required")
	}
	if !session.CanRefresh() {
		return nil, errors.New("refresh session: refresh token is required")
	}
	if c.metadata != nil && session.ClientID != c.metadata.ClientID {
		return nil, errors.New("refresh session: client ID mismatch")
	}

	build := buildRefreshRequestFactory(session, c.signingKey)
	resp, err := sendDPoPRequest(ctx, c.httpClient.Do, session.DPoPKey(), session.DPoPNonces(), "", build)
	if err != nil {
		return nil, refreshError(err)
	}
	tokens, err := readTokenResponse(resp)
	if err != nil {
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return nil, fmt.Errorf("%w: %w", model.ErrRefreshUncertain, err)
		}
		return nil, refreshError(err)
	}
	return session.WithTokens(tokens.TokenResponse, tokens.receivedAt)
}

func refreshError(err error) error {
	var failure *requestFailure
	var endpoint *model.TokenEndpointError
	// A gateway can lose the response after the upstream rotated the token.
	if (errors.As(err, &failure) && failure.uncertain) ||
		(errors.As(err, &endpoint) && (endpoint.StatusCode == http.StatusBadGateway || endpoint.StatusCode == http.StatusGatewayTimeout)) {
		return fmt.Errorf("%w: %w", model.ErrRefreshUncertain, err)
	}
	return fmt.Errorf("refresh session: %w", err)
}

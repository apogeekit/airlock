package client

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/apogeekit/airlock/model"
)

func buildRefreshRequestFactory(session *model.Session, signingKey *ecdsa.PrivateKey) RequestFactory {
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

func (c *atProtoOAuthClient) refreshSession(ctx context.Context, session *model.Session) (*model.Session, error) {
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
	resp, err := c.sendDPoPRequest(ctx, session.DPoPKey(), session.DPoPNonces(), "", build)
	if err != nil {
		var failure *requestFailure
		if errors.As(err, &failure) && failure.uncertain {
			return nil, fmt.Errorf("%w: %w", model.ErrRefreshUncertain, err)
		}
		return nil, fmt.Errorf("refresh session: %w", err)
	}
	receivedAt := time.Now()
	tokens, err := readTokenResponse(resp)
	if err != nil {
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return nil, fmt.Errorf("%w: %w", model.ErrRefreshUncertain, err)
		}
		return nil, fmt.Errorf("refresh session: %w", err)
	}
	return session.WithTokens(tokens, receivedAt)
}

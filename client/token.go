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

const maxTokenResponseSize = 64 << 10 // 64 KiB

func buildTokenRequestFactory(
	transaction *model.AuthorizationTransaction,
	signingKey *ecdsa.PrivateKey,
	code string,
) RequestFactory {
	return func(ctx context.Context) (*http.Request, error) {
		form := url.Values{
			"grant_type":    {"authorization_code"},
			"code":          {code},
			"redirect_uri":  {transaction.RedirectURI},
			"code_verifier": {transaction.PKCE.Verifier},
		}
		endpoint := transaction.AuthorizationContext.AuthorizationServer.TokenEndpoint
		return newOAuthFormRequest(ctx, endpoint, form, transaction, signingKey)
	}
}

// exchangeAuthorizationCode redeems a single-use code using the keys from PAR.
func (c *atProtoOAuthClient) exchangeAuthorizationCode(
	ctx context.Context,
	transaction *model.AuthorizationTransaction,
	code string,
) (*model.TokenResponse, error) {
	if transaction == nil {
		return nil, errors.New("exchange authorization code: transaction is required")
	}
	if transaction.IsExpired(time.Now()) {
		return nil, errors.New("exchange authorization code: transaction expired")
	}
	if code == "" {
		return nil, errors.New("exchange authorization code: code is required")
	}
	if transaction.RedirectURI == "" || transaction.PKCE.Verifier == "" || transaction.AuthorizationContext.Identity.DID == "" {
		return nil, errors.New("exchange authorization code: incomplete authorization transaction")
	}
	if _, err := model.ParseOAuthHTTPSURL(transaction.AuthorizationContext.AuthorizationServer.TokenEndpoint); err != nil {
		return nil, errors.New("exchange authorization code: invalid token endpoint")
	}

	ctx, cancel := context.WithDeadline(ctx, transaction.ExpiresAt)
	defer cancel()
	build := buildTokenRequestFactory(transaction, c.signingKey, code)
	resp, err := c.sendDPoPRequest(ctx, transaction.DPoPKey(), transaction.DPoPNonces(), "", build)
	if err != nil {
		return nil, fmt.Errorf("exchange authorization code: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("exchange authorization code: unexpected HTTP status %d", resp.StatusCode)
	}
	data, err := readJSONResponseBody(resp, maxTokenResponseSize)
	if err != nil {
		return nil, fmt.Errorf("exchange authorization code: %w", err)
	}
	tokens, err := model.ParseTokenResponse(data)
	if err != nil {
		return nil, err
	}
	if tokens.Subject != transaction.AuthorizationContext.Identity.DID {
		return nil, errors.New("exchange authorization code: token subject does not match the requested account")
	}
	return tokens, nil
}

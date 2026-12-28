package client

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/apogeekit/airlock/internal/model"
)

const maxTokenResponseSize = 64 << 10 // 64 KiB

type tokenResult struct {
	*model.TokenResponse
	receivedAt time.Time
}

func buildTokenRequestFactory(
	transaction *model.AuthorizationTransaction,
	signingKey *ecdsa.PrivateKey,
	code string,
) requestFactory {
	return func(ctx context.Context) (*http.Request, error) {
		form := url.Values{
			"client_id":     {transaction.ClientID},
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
func (c *Client) exchangeAuthorizationCode(
	ctx context.Context,
	transaction *model.AuthorizationTransaction,
	code string,
) (*tokenResult, error) {
	if transaction == nil {
		return nil, errors.New("exchange authorization code: transaction is required")
	}
	if transaction.IsExpired(time.Now()) {
		return nil, errors.New("exchange authorization code: transaction expired")
	}
	if code == "" {
		return nil, errors.New("exchange authorization code: code is required")
	}
	auth := &transaction.AuthorizationContext
	if transaction.RedirectURI == "" || transaction.PKCE.Verifier == "" {
		return nil, errors.New("exchange authorization code: incomplete authorization transaction")
	}
	switch transaction.Flow {
	case model.FlowSignIn:
		if auth.Identity.DID == "" {
			return nil, errors.New("exchange authorization code: sign-in requires an expected DID")
		}
	case model.FlowSignUp:
		if auth.Identity != (model.Identity{}) {
			return nil, errors.New("exchange authorization code: unexpected signup identity")
		}
	default:
		return nil, errors.New("exchange authorization code: unknown authorization flow")
	}

	ctx, cancel := context.WithDeadline(ctx, transaction.ExpiresAt)
	defer cancel()
	build := buildTokenRequestFactory(transaction, c.signingKey, code)
	resp, err := sendDPoPRequest(ctx, c.httpClient.Do, transaction.DPoPKey(), transaction.DPoPNonces(), "", build)
	if err != nil {
		return nil, fmt.Errorf("exchange authorization code: %w", err)
	}
	tokens, err := readTokenResponse(resp)
	if err != nil {
		return nil, fmt.Errorf("exchange authorization code: %w", err)
	}
	if transaction.Flow == model.FlowSignUp {
		identity, err := c.verifySignupIdentity(ctx, tokens.Subject, auth.AuthorizationServer.Issuer)
		if err != nil {
			return nil, fmt.Errorf("verify signup identity: %w", err)
		}
		auth.Identity = *identity
	} else if err := tokens.ValidateSubject(auth.Identity.DID); err != nil {
		return nil, fmt.Errorf("exchange authorization code: %w", err)
	}
	return tokens, nil
}

func readTokenResponse(resp *http.Response) (*tokenResult, error) {
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, readOAuthError(resp)
	}
	receivedAt := time.Now()
	data, err := readJSONResponseBody(resp, maxTokenResponseSize)
	if err != nil {
		return nil, err
	}
	tokens, err := model.ParseTokenResponse(data)
	if err != nil {
		return nil, err
	}
	return &tokenResult{TokenResponse: tokens, receivedAt: receivedAt}, nil
}

func readOAuthError(resp *http.Response) *model.TokenEndpointError {
	endpointErr := &model.TokenEndpointError{StatusCode: resp.StatusCode}
	if data, err := readLimitedResponseBody(resp.Body, maxOAuthErrorSize); err == nil {
		endpointErr.Code, _ = parseOAuthErrorCode(data)
	}
	return endpointErr
}

package client

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/apogeekit/airlock/internal/commons"
	"github.com/apogeekit/airlock/internal/model"
)

// The discovered endpoint can supply routing parameters, but not OAuth fields.
var reservedAuthorizationParams = map[string]bool{
	// Browser redirect and pushed authorization request.
	"client_id":             true,
	"request_uri":           true,
	"redirect_uri":          true,
	"response_type":         true,
	"scope":                 true,
	"state":                 true,
	"login_hint":            true,
	"code_challenge":        true,
	"code_challenge_method": true,
	"client_assertion":      true,
	"client_assertion_type": true,

	// Other authorization request parameters.
	"request":               true,
	"response_mode":         true,
	"resource":              true,
	"authorization_details": true,
	"id_token_hint":         true,
	"prompt":                true,
	"nonce":                 true,
	"dpop_jkt":              true,

	// Credentials and response fields.
	"code_verifier": true,
	"client_secret": true,
	"private_key":   true,
	"dpop_key":      true,
	"dpop_nonce":    true,
	"code":          true,
	"access_token":  true,
	"refresh_token": true,
	"id_token":      true,
	"expires_in":    true,
}

func (c *Client) StartAuthorization(
	ctx context.Context,
	handle string,
	scope string,
	sessionID string,
) (string, error) {
	if err := c.validateStart(ctx, scope, sessionID); err != nil {
		return "", err
	}

	// Discover validates the handle before any DNS or HTTP request.
	authorization, err := c.Discover(ctx, handle)
	if err != nil {
		return "", fmt.Errorf("start authorization: %w", err)
	}
	transaction, err := model.NewAuthorizationTransaction(authorization, c.metadata, scope)
	if err != nil {
		return "", fmt.Errorf("start authorization: %w", err)
	}
	return c.pushAndSave(ctx, transaction, sessionID, handle)
}

func (c *Client) StartSignup(ctx context.Context, origin, scope, sessionID string) (string, error) {
	if err := c.validateStart(ctx, scope, sessionID); err != nil {
		return "", err
	}
	server, err := c.discoverProvider(ctx, origin)
	if err != nil {
		return "", fmt.Errorf("start signup: %w", err)
	}
	transaction, err := model.NewSignupTransaction(*server, c.metadata, scope)
	if err != nil {
		return "", fmt.Errorf("start signup: %w", err)
	}
	return c.pushAndSave(ctx, transaction, sessionID, "")
}

func (c *Client) validateStart(ctx context.Context, scope, sessionID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if c.metadata == nil {
		return errors.New("start authorization: client requires WithAuthorization")
	}
	if strings.TrimSpace(sessionID) == "" {
		return errors.New("start authorization: session ID is required")
	}
	if err := c.metadata.ValidateRequestedScope(scope); err != nil {
		return fmt.Errorf("start authorization: %w", err)
	}
	return nil
}

func (c *Client) pushAndSave(ctx context.Context, transaction *model.AuthorizationTransaction, sessionID, loginHint string) (string, error) {
	par, err := c.pushAuthorizationRequest(ctx, transaction, c.signingKey, loginHint)
	if err != nil {
		return "", fmt.Errorf("start authorization: %w", err)
	}
	redirectURL, err := buildAuthorizationURL(
		transaction.AuthorizationContext.AuthorizationServer.AuthorizationEndpoint,
		transaction.ClientID,
		par.RequestURI,
	)
	if err != nil {
		return "", fmt.Errorf("start authorization: %w", err)
	}

	// RFC 9126 §2.2 limits use of the request URI, not the callback lifetime.
	parDeadline := par.receivedAt.Add(time.Duration(par.ExpiresIn) * time.Second)
	saveCtx, cancel := context.WithDeadline(ctx, parDeadline)
	defer cancel()
	if err := checkRedirectDeadline(saveCtx); err != nil {
		return "", err
	}
	if err := c.transactionStore.Save(saveCtx, sessionID, transaction); err != nil {
		var storageErr *model.StorageError
		if !errors.As(err, &storageErr) {
			err = &model.StorageError{Cause: err}
		}
		return "", fmt.Errorf("start authorization: save transaction: %w", err)
	}
	if err := checkRedirectDeadline(saveCtx); err != nil {
		return "", err
	}
	return redirectURL, nil
}

// A store can report success after the PAR or caller deadline but before the
// context's timer fires. Check the effective deadline as well as cancellation.
func checkRedirectDeadline(ctx context.Context) error {
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		return fmt.Errorf("start authorization: redirect deadline reached: %w", context.DeadlineExceeded)
	}
	return ctx.Err()
}

func (c *Client) fetchAuthorizationServerMetadata(
	ctx context.Context,
	issuer string,
) (*model.AuthorizationServerMetadata, error) {
	issuer = strings.TrimSuffix(issuer, "/")
	if err := model.ValidateAuthorizationServerOrigin(issuer); err != nil {
		return nil, fmt.Errorf("fetch authorization server metadata: invalid issuer: %w", err)
	}

	endpoint := commons.BuildEndpointURL(issuer, commons.AuthorizationServerMetadataPath)
	data, err := c.fetchOAuthMetadata(ctx, endpoint)
	if err != nil {
		return nil, fmt.Errorf("fetch authorization server metadata: %w", err)
	}
	metadata, err := model.ParseAuthorizationServerMetadata(data)
	if err != nil {
		return nil, fmt.Errorf("fetch authorization server metadata: %w", err)
	}
	if metadata.Issuer != issuer {
		return nil, fmt.Errorf("fetch authorization server metadata: issuer %q does not match expected issuer %q", metadata.Issuer, issuer)
	}
	return metadata, nil
}

// buildAuthorizationURL adds only the two post-PAR parameters to the discovered
// authorization endpoint. The request_uri is an opaque reference, not a URL to fetch.
func buildAuthorizationURL(
	authorizationEndpoint string,
	clientID string,
	requestURI string,
) (string, error) {
	endpoint, err := model.ParseOAuthHTTPSURL(authorizationEndpoint)
	if err != nil {
		return "", errors.New("build authorization URL: invalid authorization endpoint")
	}
	if err := model.ValidateConfidentialClientID(clientID); err != nil {
		return "", errors.New("build authorization URL: invalid client_id")
	}
	if err := model.ValidatePARRequestURI(requestURI); err != nil {
		return "", fmt.Errorf("build authorization URL: %w", err)
	}

	// URL.Query silently drops malformed parameters, which can hide conflicts.
	query, err := url.ParseQuery(endpoint.RawQuery)
	if err != nil {
		return "", errors.New("build authorization URL: invalid authorization endpoint query")
	}
	for name := range query {
		if reservedAuthorizationParams[strings.ToLower(name)] {
			return "", fmt.Errorf("build authorization URL: conflicting parameter %q", name)
		}
	}

	query.Set("client_id", clientID)
	query.Set("request_uri", requestURI)
	endpoint.RawQuery = query.Encode()
	return endpoint.String(), nil
}

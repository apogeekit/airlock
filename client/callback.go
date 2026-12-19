package client

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/apogeekit/airlock/model"
)

func (c *atProtoOAuthClient) CompleteAuthorization(
	ctx context.Context,
	rawQuery string,
	sessionID string,
) (*model.Session, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	callback, err := model.ParseAuthorizationCallback(rawQuery)
	if err != nil {
		return nil, err
	}
	transaction, err := c.consumeAuthorizationCallback(ctx, callback, sessionID)
	if err != nil {
		return nil, err
	}
	tokens, err := c.exchangeAuthorizationCode(ctx, transaction, callback.Code)
	if err != nil {
		return nil, err
	}
	if transaction.IsExpired(time.Now()) {
		return nil, model.ErrLoginNotFound
	}
	return model.NewSession(transaction, tokens.TokenResponse, tokens.receivedAt)
}

// consumeAuthorizationCallback binds a parsed callback to its initiating session.
// Once Take succeeds, even a denial or issuer mismatch consumes the login.
func (c *atProtoOAuthClient) consumeAuthorizationCallback(
	ctx context.Context,
	callback *model.AuthorizationCallback,
	sessionID string,
) (*model.AuthorizationTransaction, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if c.transactionStore == nil {
		return nil, errors.New("authorization callback: client requires WithAuthorization")
	}
	if strings.TrimSpace(sessionID) == "" {
		return nil, errors.New("authorization callback: session ID is required")
	}
	if callback == nil || callback.State == "" || callback.Issuer == "" ||
		(callback.Code == "" && callback.Error == "") {
		return nil, errors.New("authorization callback: incomplete callback")
	}

	transaction, err := c.transactionStore.Take(ctx, sessionID, callback.State)
	if err != nil {
		var backend *model.StorageError
		if !errors.Is(err, model.ErrLoginNotFound) && !errors.Is(err, context.Canceled) &&
			!errors.Is(err, context.DeadlineExceeded) && !errors.As(err, &backend) {
			err = &model.StorageError{Cause: err}
		}
		return nil, fmt.Errorf("authorization callback: take transaction: %w", err)
	}
	if transaction == nil || transaction.IsExpired(time.Now()) || transaction.State != callback.State {
		return nil, model.ErrLoginNotFound
	}
	// A shared store may serve several deployments. Only the initiating
	// client may redeem a code, even if two clients share a signing key.
	if c.metadata != nil && (transaction.ClientID != c.metadata.ClientID ||
		transaction.RedirectURI != c.metadata.RedirectURIs[0]) {
		return nil, model.ErrLoginNotFound
	}

	// RFC 9207 requires an exact issuer match, including on error responses.
	if callback.Issuer != transaction.AuthorizationContext.AuthorizationServer.Issuer {
		return nil, errors.New("authorization callback: issuer mismatch")
	}
	if callback.Error != "" {
		return nil, &model.AuthorizationError{Code: callback.Error}
	}
	return transaction, nil
}

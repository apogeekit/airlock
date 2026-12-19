package client

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/apogeekit/airlock/model"
	"github.com/apogeekit/airlock/storage"
)

func (c *atProtoOAuthClient) GetSession(ctx context.Context, sessionID string) (*model.Session, error) {
	if err := c.checkSessionRequest(ctx, sessionID); err != nil {
		return nil, err
	}
	initial, err := c.loadSession(ctx, sessionID)
	if err != nil || !initial.NeedsRefresh(time.Now(), c.refreshBuffer) {
		return initial, err
	}
	return c.refreshStoredSession(ctx, sessionID, initial, false)
}

// A 401 can arrive after another request has already rotated the token.
func (c *atProtoOAuthClient) refreshStoredSession(ctx context.Context, sessionID string, initial *model.Session, rejected bool) (*model.Session, error) {
	store, ok := c.sessionStore.(storage.RefreshableSessionStore)
	if !ok {
		// Get followed by Save could replay a token or undo logout.
		if !rejected && !initial.IsAccessTokenExpired(time.Now()) {
			return initial, nil
		}
		return nil, requireLogin(model.ErrSessionExpired)
	}
	err := store.Refresh(ctx, sessionID, initial, func(ctx context.Context, current *model.Session) (*model.Session, error) {
		if !initial.SameLogin(current) {
			return nil, storage.ErrSessionChanged
		}
		if rejected {
			if current.AccessToken != initial.AccessToken {
				return nil, nil
			}
		} else if !current.NeedsRefresh(time.Now(), c.refreshBuffer) {
			return nil, nil
		}
		if !current.CanRefresh() {
			return nil, model.ErrSessionExpired
		}
		return c.refreshSession(ctx, current)
	})
	if err != nil {
		switch {
		case errors.Is(err, storage.ErrSessionNotFound), errors.Is(err, storage.ErrSessionChanged),
			errors.Is(err, model.ErrSessionExpired), errors.Is(err, model.ErrInvalidGrant),
			errors.Is(err, model.ErrSigningKeyUnavailable), errors.Is(err, model.ErrTokenSubjectMismatch):
			return nil, requireLogin(err)
		}
		return nil, fmt.Errorf("get session: %w", err)
	}
	// Another caller may have performed the refresh.
	session, err := c.loadSession(ctx, sessionID)
	if err != nil {
		return nil, err
	}
	if !initial.SameLogin(session) {
		return nil, requireLogin(storage.ErrSessionChanged)
	}
	if session.IsAccessTokenExpired(time.Now()) || (rejected && session.AccessToken == initial.AccessToken) {
		return nil, requireLogin(model.ErrSessionExpired)
	}
	return session, nil
}

func (c *atProtoOAuthClient) DeleteSession(ctx context.Context, sessionID string) error {
	if err := c.checkSessionRequest(ctx, sessionID); err != nil {
		return err
	}
	if err := c.sessionStore.Delete(ctx, sessionID); err != nil {
		return fmt.Errorf("delete session: %w", sessionStoreError(err))
	}
	return nil
}

func (c *atProtoOAuthClient) checkSessionRequest(ctx context.Context, sessionID string) error {
	if c.sessionStore == nil {
		return errors.New("client requires WithSessionStore")
	}
	if strings.TrimSpace(sessionID) == "" {
		return errors.New("session ID is required")
	}
	return ctx.Err()
}

func requireLogin(reason error) error {
	return fmt.Errorf("%w: %w", model.ErrReauthenticationRequired, reason)
}

func sessionStoreError(err error) error {
	var backend *model.StorageError
	switch {
	case errors.Is(err, storage.ErrSessionNotFound), errors.Is(err, storage.ErrSessionChanged):
		return requireLogin(err)
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded),
		errors.Is(err, model.ErrRefreshUncertain), errors.As(err, &backend):
		return err
	default:
		return &model.StorageError{Cause: err}
	}
}

func (c *atProtoOAuthClient) loadSession(ctx context.Context, sessionID string) (*model.Session, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	session, err := c.sessionStore.Get(ctx, sessionID)
	if err != nil {
		return nil, fmt.Errorf("get session: %w", sessionStoreError(err))
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if session == nil {
		return nil, requireLogin(storage.ErrSessionNotFound)
	}
	if c.metadata != nil && session.ClientID != c.metadata.ClientID {
		return nil, requireLogin(errors.New("client ID mismatch"))
	}
	if c.signingKey == nil || session.ClientSigningKeyID == "" || session.ClientSigningKeyID != c.signingKeyID {
		return nil, requireLogin(model.ErrSigningKeyUnavailable)
	}
	if !model.ValidDPoPAccessToken(session.AccessToken) || session.DPoPKey() == nil || session.DPoPNonces() == nil {
		return nil, requireLogin(errors.New("incomplete stored session"))
	}
	return session, nil
}

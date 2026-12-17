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
	if c.sessionStore == nil {
		return nil, errors.New("get session: client requires WithSessionStore")
	}
	if strings.TrimSpace(sessionID) == "" {
		return nil, errors.New("get session: session ID is required")
	}
	initial, err := c.loadSession(ctx, sessionID)
	if err != nil || !initial.NeedsRefresh(time.Now(), c.refreshBuffer) {
		return initial, err
	}

	err = c.sessionStore.Refresh(ctx, sessionID, initial, func(ctx context.Context, current *model.Session) (*model.Session, error) {
		if !initial.SameLogin(current) {
			return nil, storage.ErrSessionChanged
		}
		if !current.NeedsRefresh(time.Now(), c.refreshBuffer) {
			return nil, nil
		}
		if !current.CanRefresh() {
			return nil, model.ErrSessionExpired
		}
		return c.refreshSession(ctx, current)
	})
	if err != nil {
		return nil, fmt.Errorf("get session: %w", err)
	}
	// Another caller may have performed the refresh.
	session, err := c.loadSession(ctx, sessionID)
	if err != nil {
		return nil, err
	}
	if !initial.SameLogin(session) {
		return nil, storage.ErrSessionChanged
	}
	if session.IsAccessTokenExpired(time.Now()) {
		return nil, model.ErrSessionExpired
	}
	return session, nil
}

func (c *atProtoOAuthClient) loadSession(ctx context.Context, sessionID string) (*model.Session, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	session, err := c.sessionStore.Get(ctx, sessionID)
	if err != nil {
		return nil, fmt.Errorf("get session: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if session == nil {
		return nil, storage.ErrSessionNotFound
	}
	if c.metadata != nil && session.ClientID != c.metadata.ClientID {
		return nil, errors.New("get session: client ID mismatch")
	}
	return session, nil
}

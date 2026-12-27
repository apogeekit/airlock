package airlock

import (
	"context"
	"crypto/rand"
	"errors"
	"sync"
	"testing"

	"github.com/apogeekit/airlock/storage"
)

// This test backend shares only ciphertext and lookup keys across two
// independently initialized clients. No transaction object crosses instances.
type encryptedLogins struct {
	rows   *sync.Map
	cipher *storage.TransactionCipher
}

type loginRow struct {
	browser string
	sealed  []byte
}

func (s encryptedLogins) Save(_ context.Context, browser string, tx *storage.AuthorizationTransaction) error {
	sealed, err := s.cipher.Seal(browser, tx)
	if err != nil {
		return err
	}
	if _, duplicate := s.rows.LoadOrStore(tx.State, &loginRow{browser, sealed}); duplicate {
		return storage.ErrDuplicateState
	}
	return nil
}

func (s encryptedLogins) Take(_ context.Context, browser, state string) (*storage.AuthorizationTransaction, error) {
	raw, ok := s.rows.Load(state)
	if !ok || raw.(*loginRow).browser != browser || !s.rows.CompareAndDelete(state, raw) {
		return nil, storage.ErrLoginNotFound
	}
	return s.cipher.Open(browser, state, raw.(*loginRow).sealed)
}

func TestLoginAcrossInstances(t *testing.T) {
	t.Run("sign-in", func(t *testing.T) { testLoginAcrossInstances(t, (*testProvider).start) })
	t.Run("signup", func(t *testing.T) { testLoginAcrossInstances(t, (*testProvider).signup) })
}

func testLoginAcrossInstances(t *testing.T, start func(*testProvider, *Client) Callback) {
	var rows sync.Map
	key := make([]byte, 32)
	rand.Read(key)
	cfg := testConfig(t)
	p := &testProvider{t: t}
	instance := func() *Client {
		cipher, err := storage.NewTransactionCipher(key)
		if err != nil {
			t.Fatal(err)
		}
		cfg.Stores.Transactions = encryptedLogins{&rows, cipher}
		return p.client(cfg)
	}
	one, two := instance(), instance()
	ctx := t.Context()
	callback := start(p, one)
	wrong := callback
	wrong.BrowserID = "different browser"
	if _, err := two.CompleteAuthorization(ctx, wrong); !errors.Is(err, ErrLoginNotFound) {
		t.Fatal("wrong browser retrieved the login")
	}
	login, err := two.CompleteAuthorization(ctx, callback)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := one.CompleteAuthorization(ctx, callback); !errors.Is(err, ErrLoginNotFound) || p.exchanges != 1 {
		t.Fatal("pending login consumed twice")
	}
	if _, err := one.Query(ctx, login.SessionID, "com.atproto.server.getSession", nil); err != nil {
		t.Fatal(err)
	}
	if err := two.DeleteSession(ctx, login.SessionID); err != nil {
		t.Fatal(err)
	}
	if _, err := one.GetSession(ctx, login.SessionID); !errors.Is(err, ErrReauthenticationRequired) {
		t.Fatal("logged-out session survived on the first instance")
	}
}
